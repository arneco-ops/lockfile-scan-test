service HealthService @(path: '/health') {
  function ping() returns String;
}
