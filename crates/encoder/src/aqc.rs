//! Adaptive Quality Controller (AQC).
//!
//! Continuously adjusts bitrate, frame rate, resolution scale, dependency
//! depth and stale-frame dropping from RTT, jitter, loss, encoder/GPU time and
//! render queue depth. Pure logic, fully unit-tested.

#[derive(Debug, Clone, PartialEq)]
pub struct AqcConfig {
    pub min_bitrate_kbps: u32,
    pub max_bitrate_kbps: u32,
    pub min_fps: u32,
    pub max_fps: u32,
    pub target_queue_depth: u32,
    pub max_dependency_depth: u32,
}

impl Default for AqcConfig {
    fn default() -> Self {
        Self {
            min_bitrate_kbps: 300,
            max_bitrate_kbps: 12_000,
            min_fps: 5,
            max_fps: 60,
            target_queue_depth: 2,
            max_dependency_depth: 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AqcSample {
    pub rtt_ms: f32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub encoder_time_ms: f32,
    pub gpu_util_pct: f32,
    pub render_queue_depth: u32,
    pub frame_age_ms: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct QualitySettings {
    pub bitrate_kbps: u32,
    pub max_fps: u32,
    pub scale: f32,
    pub dependency_depth: u32,
    pub drop_stale: bool,
    pub request_keyframe: bool,
}

#[derive(Debug, Clone)]
pub struct AdaptiveQualityController {
    config: AqcConfig,
    settings: QualitySettings,
    samples: u64,
}

impl AdaptiveQualityController {
    pub fn new(config: AqcConfig) -> Self {
        let settings = QualitySettings {
            bitrate_kbps: 4000,
            max_fps: 30,
            scale: 1.0,
            dependency_depth: 3,
            drop_stale: true,
            request_keyframe: false,
        };
        Self {
            config,
            settings,
            samples: 0,
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(AqcConfig::default())
    }

    pub fn settings(&self) -> &QualitySettings {
        &self.settings
    }

    pub fn samples_processed(&self) -> u64 {
        self.samples
    }

    /// Process one telemetry sample and return the updated settings.
    pub fn on_sample(&mut self, s: AqcSample) -> QualitySettings {
        self.samples += 1;
        let cfg = &self.config;
        let mut q = self.settings.clone();
        q.request_keyframe = false;

        let congested = s.loss_pct >= 2.0 || s.rtt_ms >= 150.0;
        let healthy = s.rtt_ms <= 60.0 && s.loss_pct < 1.0 && s.jitter_ms <= 20.0;

        if congested {
            q.bitrate_kbps = ((q.bitrate_kbps as f64) * 0.8) as u32;
            q.bitrate_kbps = q.bitrate_kbps.max(cfg.min_bitrate_kbps);
            q.max_fps = q.max_fps.saturating_sub(5).max(cfg.min_fps);
            q.dependency_depth = q.dependency_depth.saturating_sub(1).max(1);
            if s.loss_pct >= 5.0 {
                q.request_keyframe = true;
            }
        } else if healthy && s.render_queue_depth <= cfg.target_queue_depth {
            q.bitrate_kbps = (q.bitrate_kbps + 100).min(cfg.max_bitrate_kbps);
            q.max_fps = (q.max_fps + 2).min(cfg.max_fps);
            q.dependency_depth = (q.dependency_depth + 1).min(cfg.max_dependency_depth);
        }

        // Encoder / GPU pressure -> reduce resolution scale.
        if s.encoder_time_ms > 12.0 || s.gpu_util_pct > 90.0 {
            q.scale = (q.scale * 0.9).max(0.5);
        } else if s.encoder_time_ms < 6.0 && s.gpu_util_pct < 70.0 {
            q.scale = (q.scale * 1.05).min(1.0);
        }

        // Stale frame policy: bound queue to 1-2 frames and drop old frames.
        q.drop_stale =
            s.render_queue_depth > cfg.target_queue_depth || s.frame_age_ms > 100.0;

        self.settings = q.clone();
        q
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_sample() -> AqcSample {
        AqcSample {
            rtt_ms: 30.0,
            jitter_ms: 5.0,
            loss_pct: 0.0,
            encoder_time_ms: 4.0,
            gpu_util_pct: 50.0,
            render_queue_depth: 1,
            frame_age_ms: 20.0,
        }
    }

    #[test]
    fn healthy_link_increases_bitrate_and_fps() {
        let mut aqc = AdaptiveQualityController::with_defaults();
        let before = aqc.settings().clone();
        let after = aqc.on_sample(base_sample());
        assert!(after.bitrate_kbps > before.bitrate_kbps);
        assert!(after.max_fps >= before.max_fps);
        assert!(!after.drop_stale);
    }

    #[test]
    fn congestion_lowers_bitrate_fps_depth_and_requests_keyframe() {
        let mut aqc = AdaptiveQualityController::with_defaults();
        let before = aqc.settings().clone();
        let mut s = base_sample();
        s.loss_pct = 6.0;
        s.rtt_ms = 200.0;
        let after = aqc.on_sample(s);
        assert!(after.bitrate_kbps < before.bitrate_kbps);
        assert!(after.max_fps < before.max_fps);
        assert!(after.dependency_depth < before.dependency_depth);
        assert!(after.request_keyframe);
    }

    #[test]
    fn high_gpu_or_encoder_time_lowers_scale() {
        let mut aqc = AdaptiveQualityController::with_defaults();
        let before = aqc.settings().scale;
        let mut s = base_sample();
        s.gpu_util_pct = 97.0;
        let after = aqc.on_sample(s);
        assert!(after.scale < before);
        let mut s2 = base_sample();
        s2.encoder_time_ms = 18.0;
        let after2 = aqc.on_sample(s2);
        assert!(after2.scale <= after.scale);
    }

    #[test]
    fn deep_render_queue_enables_stale_drop() {
        let mut aqc = AdaptiveQualityController::with_defaults();
        let mut s = base_sample();
        s.render_queue_depth = 5;
        let after = aqc.on_sample(s);
        assert!(after.drop_stale);
    }

    #[test]
    fn values_stay_clamped() {
        let mut aqc = AdaptiveQualityController::with_defaults();
        for _ in 0..200 {
            let mut s = base_sample();
            s.loss_pct = 50.0;
            s.rtt_ms = 900.0;
            s.gpu_util_pct = 100.0;
            s.encoder_time_ms = 99.0;
            let q = aqc.on_sample(s);
            assert!(q.bitrate_kbps >= aqc.config.min_bitrate_kbps);
            assert!(q.max_fps >= aqc.config.min_fps);
            assert!(q.scale >= 0.5 && q.scale <= 1.0);
            assert!(q.dependency_depth >= 1);
        }
    }
}
