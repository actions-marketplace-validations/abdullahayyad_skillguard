# Tables (Azure Data Explorer, database Samples)

- `StormEvents`: StartTime (datetime), EndTime (datetime), EpisodeId (int), EventId (int), State (string), EventType (string), InjuriesDirect (int), DamageProperty (int), BeginLat (real), BeginLon (real), EventNarrative (string), StormSummary (dynamic: {TotalDamages, StartTime, EndTime, Details: {Description, Location}})
- `nyc_taxi`: ~165 million rows. pickup_datetime (datetime), pickup_longitude (real), pickup_latitude (real), fare_amount (real), ...
- `AppLogs`: ~2 billion rows over 90 days. Timestamp (datetime), Level (string), Message (string), Properties (dynamic: {userId, region, durationMs})
