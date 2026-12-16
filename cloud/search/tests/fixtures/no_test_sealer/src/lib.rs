pub fn leak() -> impl sb_cloud_search::Sealer {
    sb_cloud_search::TestSealer::new([0; 32])
}
