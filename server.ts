import express from "express";
import { createServer as createViteServer } from "vite";
import mysql from "mysql2/promise";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import path from "path";
import { createServer } from "http";
import { Server } from "socket.io";
import axios from "axios";
import dotenv from "dotenv";

dotenv.config();

const app = express();
const httpServer = createServer(app);
const io = new Server(httpServer, {
  cors: {
    origin: "*",
    methods: ["GET", "POST"]
  }
});

const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "eco-route-secret-key-2026";

// Initialize Database Connection Pool
const pool = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'ecoroute',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

async function initializeDatabase() {
  try {
    // Attempt connection
    const connection = await pool.getConnection();
    console.log("Successfully connected to MySQL database: ecoroute");
    
    // Ensure users table has needed columns (bio, avatar_url)
    try {
      await connection.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS bio TEXT");
      await connection.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url VARCHAR(255)");
      await connection.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS location VARCHAR(255)");
    } catch (e) {
      // Columns might already exist or DB doesn't support IF NOT EXISTS in ALTER for some versions
    }

    // Ensure community_posts has image_url as LONGTEXT for base64 support
    try {
      await connection.query("ALTER TABLE community_posts MODIFY COLUMN image_url LONGTEXT");
    } catch (e) {}

    // Check if the admin user exists
    const [rows]: any = await connection.query("SELECT * FROM users WHERE username = 'admin'");
    if (rows.length === 0) {
      const hashedPassword = bcrypt.hashSync("admin123", 10);
      await connection.query(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        ["admin", hashedPassword, "Admin"]
      );
      console.log("Admin user created.");
    }
    
    // Check if eco_stats exists
    const [statsRows]: any = await connection.query("SELECT COUNT(*) as count FROM eco_stats");
    if (statsRows[0].count === 0) {
      await connection.query("INSERT INTO eco_stats (total_carbon_saved, total_trips, total_distance) VALUES (0, 0, 0)");
      console.log("Initial eco_stats created.");
    }

    connection.release();
  } catch (err: any) {
    console.error("Failed to connect to the database. Please ensure MySQL is running and the 'ecoroute' database is created using the provided schema.");
    console.error("Error Details:", err.message);
  }
}

initializeDatabase();

app.use(express.json());

// Auth Middleware
const authenticateToken = async (req: any, res: any, next: any) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.sendStatus(401);

  jwt.verify(token, JWT_SECRET, async (err: any, user: any) => {
    if (err) return res.sendStatus(403);
    
    try {
      const [rows]: any = await pool.query("SELECT id FROM users WHERE id = ?", [user.id]);
      if (rows.length === 0) {
        return res.status(401).json({ error: "User no longer exists. Please login again." });
      }
      req.user = user;
      next();
    } catch (dbErr) {
      return res.status(500).json({ error: "Database error during authentication." });
    }
  });
};

// --- Socket.io Logic ---
io.on("connection", (socket) => {
  console.log("New client connected:", socket.id);

  socket.on("join-trip", (tripId) => {
    socket.join(`trip-${tripId}`);
  });

  socket.on("update-location", (data) => {
    const { tripId, location, userId, username } = data;
    io.to(`trip-${tripId}`).emit("location-updated", { userId, username, location, timestamp: new Date() });
  });

  socket.on("trigger-sos", (data) => {
    const { tripId, userId, username, location, message } = data;
    io.to(`trip-${tripId}`).emit("sos-alert", { userId, username, location, message: message || "Emergency SOS triggered!", timestamp: new Date() });
  });

  socket.on("disconnect", () => {
    console.log("Client disconnected:", socket.id);
  });
});

// --- API Endpoints ---

// Register
app.post("/api/auth/register", async (req, res) => {
  const { username, password, role = "user" } = req.body;
  try {
    const hashedPassword = bcrypt.hashSync(password, 10);
    const [result]: any = await pool.query(
      "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
      [username, hashedPassword, role]
    );
    res.status(201).json({ id: result.insertId, username, role });
  } catch (error: any) {
    if (error.code === 'ECONNREFUSED') {
      res.status(500).json({ error: "Cannot connect to MySQL. Ensure MySQL/XAMPP is running." });
    } else if (error.code === 'ER_ACCESS_DENIED_ERROR') {
      res.status(500).json({ error: "MySQL Access Denied! Update DB_PASSWORD in .env file." });
    } else if (error.code === 'ER_BAD_DB_ERROR') {
      res.status(500).json({ error: "Database 'ecoroute' not found." });
    } else {
      res.status(400).json({ error: `Database Error: ${error.message || 'Username already exists'}` });
    }
  }
});

// Login
app.post("/api/auth/login", async (req, res) => {
  const { username, password } = req.body;
  try {
    const [rows]: any = await pool.query("SELECT * FROM users WHERE username = ?", [username]);
    const user = rows[0];

    if (user && bcrypt.compareSync(password, user.password)) {
      const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET);
      res.json({ token, user: { id: user.id, username: user.username, role: user.role } });
    } else {
      res.status(401).json({ error: "Invalid credentials" });
    }
  } catch (error: any) {
    if (error.code === 'ECONNREFUSED') {
      res.status(500).json({ error: "Cannot connect to MySQL. Ensure MySQL/XAMPP is running." });
    } else if (error.code === 'ER_ACCESS_DENIED_ERROR') {
      res.status(500).json({ error: "MySQL Access Denied! Update DB_PASSWORD in .env file." });
    } else if (error.code === 'ER_BAD_DB_ERROR') {
      res.status(500).json({ error: "Database 'ecoroute' not found." });
    } else {
      res.status(500).json({ error: `Login failed: ${error.message || 'Server error'}` });
    }
  }
});

// Profile Management
app.get("/api/user/profile", authenticateToken, async (req: any, res) => {
  try {
    const [rows]: any = await pool.query("SELECT id, username, email, role, bio, avatar_url, location FROM users WHERE id = ?", [req.user.id]);
    if (rows.length === 0) return res.status(404).json({ error: "User not found" });
    res.json(rows[0]);
  } catch (error) {
    res.status(500).json({ error: "Failed to fetch profile" });
  }
});

app.put("/api/user/profile", authenticateToken, async (req: any, res) => {
  const { username, email, bio, avatar_url, location } = req.body;
  try {
    await pool.query(
      "UPDATE users SET username = ?, email = ?, bio = ?, avatar_url = ?, location = ? WHERE id = ?",
      [username, email, bio, avatar_url, location, req.user.id]
    );
    res.json({ message: "Profile updated successfully" });
  } catch (error) {
    res.status(500).json({ error: "Failed to update profile" });
  }
});

// Find Route & Calculate Eco Score
app.post("/api/routes/find", authenticateToken, async (req: any, res) => {
  const { start, end, vehicleType = 'car', fuelType = 'petrol' } = req.body;
  
  try {
    let startCoords: [number, number] = [51.505, -0.09];
    let endCoords: [number, number] = [51.512, -0.108];
    let distance = 5.0;
    let route: [number, number][] = [];

    // Geocoding and OSRM logic...
    try {
      const startRes = await axios.get(`https://nominatim.openstreetmap.org/search?format=json&q=${encodeURIComponent(start)}`, { headers: { 'User-Agent': 'EcoRouteApp/1.0' } });
      const endRes = await axios.get(`https://nominatim.openstreetmap.org/search?format=json&q=${encodeURIComponent(end)}`, { headers: { 'User-Agent': 'EcoRouteApp/1.0' } });
      if (startRes.data.length > 0) startCoords = [parseFloat(startRes.data[0].lat), parseFloat(startRes.data[0].lon)];
      if (endRes.data.length > 0) endCoords = [parseFloat(endRes.data[0].lat), parseFloat(endRes.data[0].lon)];

      const profile = vehicleType === 'walking' ? 'foot' : (vehicleType === 'bike' ? 'bicycle' : 'driving');
      const routeRes = await axios.get(`https://router.project-osrm.org/route/v1/${profile}/${startCoords[1]},${startCoords[0]};${endCoords[1]},${endCoords[0]}?overview=full&geometries=geojson`);
      
      if (routeRes.data.routes && routeRes.data.routes.length > 0) {
        distance = parseFloat((routeRes.data.routes[0].distance / 1000).toFixed(2));
        route = routeRes.data.routes[0].geometry.coordinates.map((coord: any) => [coord[1], coord[0]]);
      }
    } catch (apiError) {
      distance = parseFloat((Math.random() * 15 + 2).toFixed(2));
      route = [startCoords, [(startCoords[0] + endCoords[0]) / 2, (startCoords[1] + endCoords[1]) / 2], endCoords];
    }

    const emissionFactors: any = { walking: 0, bike: 0, bus: 0.08, car: fuelType === 'electric' ? 0.05 : (fuelType === 'diesel' ? 0.171 : 0.17) };
    const carbonEmission = parseFloat((distance * emissionFactors[vehicleType]).toFixed(2));
    const baselineEmission = parseFloat((distance * 0.17).toFixed(2));
    const carbonSaved = parseFloat(Math.max(0, baselineEmission - carbonEmission).toFixed(2));

    let ecoScore = 100;
    if (vehicleType === 'car') {
      if (fuelType === 'petrol') ecoScore = 60;
      else if (fuelType === 'diesel') ecoScore = 55;
      else if (fuelType === 'electric') ecoScore = 88;
    } else if (vehicleType === 'bus') ecoScore = 92;

    if (vehicleType !== 'walking' && vehicleType !== 'bike' && distance > 15) {
      ecoScore -= Math.min(20, Math.floor(distance / 10));
    }
    
    const safetyScore = Math.min(100, ecoScore + 10);
    const ecoRecommendation = ecoScore >= 90 ? "Outstanding choice!" : ecoScore >= 70 ? "Good choice." : "Consider public transport.";

    // Save trip
    const [result]: any = await pool.query(
      "INSERT INTO trips (user_id, start_location, end_location, distance, eco_score, carbon_emission, trip_status) VALUES (?, ?, ?, ?, ?, ?, ?)",
      [req.user.id, start, end, distance, ecoScore, carbonEmission, 'Completed']
    );
    const tripId = result.insertId;

    await pool.query("UPDATE eco_stats SET total_carbon_saved = total_carbon_saved + ?, total_trips = total_trips + 1", [carbonSaved]);

    if (req.user.role === 'Driver') {
      const [driverRows]: any = await pool.query("SELECT * FROM drivers WHERE user_id = ?", [req.user.id]);
      if (driverRows.length > 0) {
        const driver = driverRows[0];
        const newAvgScore = ((driver.eco_score * driver.trips_completed) + ecoScore) / (driver.trips_completed + 1);
        await pool.query("UPDATE drivers SET eco_score = ?, trips_completed = trips_completed + 1 WHERE user_id = ?", [newAvgScore, req.user.id]);
      } else {
        await pool.query("INSERT INTO drivers (user_id, eco_score, trips_completed) VALUES (?, ?, ?)", [req.user.id, ecoScore, 1]);
      }
    }

    res.json({ id: tripId, start, end, distance, ecoScore, safetyScore, carbonSaved, carbonEmission, ecoRecommendation, route });
  } catch (error: any) {
    res.status(500).json({ error: "Failed to process route" });
  }
});

// Dashboard Stats
app.get("/api/dashboard/stats", authenticateToken, async (req: any, res) => {
  try {
    const [userTrips]: any = await pool.query("SELECT * FROM trips WHERE user_id = ? ORDER BY created_at DESC", [req.user.id]);
    const [statsRows]: any = await pool.query(`
      SELECT 
        SUM(distance) as totalDistance, 
        AVG(eco_score) as avgEcoScore,
        SUM(GREATEST(0, (distance * 0.15) - carbon_emission)) as carbonSaved
      FROM trips 
      WHERE user_id = ?
    `, [req.user.id]);
    
    const stats = statsRows[0];

    res.json({
      trips: userTrips,
      totalTrips: userTrips.length,
      totalDistance: stats.totalDistance || 0,
      avgEcoScore: Math.round(stats.avgEcoScore || 0),
      carbonSaved: parseFloat((stats.carbonSaved || 0).toFixed(2))
    });
  } catch (err) {
    res.status(500).json({ error: "Failed to load dashboard stats" });
  }
});

// Trip History
app.get("/api/trips/history", authenticateToken, async (req: any, res) => {
  try {
    const [trips]: any = await pool.query("SELECT * FROM trips WHERE user_id = ? ORDER BY created_at DESC", [req.user.id]);
    res.json(trips);
  } catch (err) {
    res.status(500).json({ error: "Failed to load history" });
  }
});

// Leaderboard
app.get("/api/leaderboard", async (req, res) => {
  try {
    const [leaderboard]: any = await pool.query(`
      SELECT u.username, SUM(t.eco_score) as total_eco_score, SUM(GREATEST(0, (t.distance * 0.15) - t.carbon_emission)) as carbon_saved
      FROM users u
      JOIN trips t ON u.id = t.user_id
      GROUP BY u.id
      ORDER BY total_eco_score DESC
      LIMIT 10
    `);
    res.json(leaderboard);
  } catch (error) {
    res.status(500).json({ error: "Failed to load leaderboard" });
  }
});

// Admin Stats
app.get("/api/admin/users", authenticateToken, async (req: any, res) => {
  if (req.user.role !== 'Admin') return res.sendStatus(403);
  try {
    const [users]: any = await pool.query("SELECT id, username, role FROM users");
    const [trips]: any = await pool.query("SELECT t.*, u.username FROM trips t JOIN users u ON t.user_id = u.id ORDER BY t.created_at DESC");
    const [globalStats]: any = await pool.query("SELECT * FROM eco_stats LIMIT 1");

    res.json({ users, trips, globalStats: globalStats[0] });
  } catch (error) {
    res.status(500).json({ error: "Failed to load admin stats" });
  }
});

// Delete User
app.delete("/api/admin/users/:id", authenticateToken, async (req: any, res) => {
  if (req.user.role !== 'Admin') return res.sendStatus(403);
  const { id } = req.params;
  try {
    await pool.query("DELETE FROM trips WHERE user_id = ?", [id]);
    await pool.query("DELETE FROM drivers WHERE user_id = ?", [id]);
    await pool.query("DELETE FROM users WHERE id = ?", [id]);
    res.json({ message: "User deleted successfully" });
  } catch (error) {
    res.status(500).json({ error: "Failed to delete user" });
  }
});

// Fuel Monitoring
app.post("/api/fuel/log", authenticateToken, async (req: any, res) => {
  const { fuelLevel } = req.body;
  try {
    // Assuming a generic vehicle_id = 1 for user to map to fuel_logs schema
    await pool.query("INSERT INTO fuel_logs (vehicle_id, fuel_level, fuel_added) VALUES (?, ?, ?)", [1, fuelLevel, 0]);
    res.status(201).json({ message: "Fuel level logged" });
  } catch (error) {
    res.status(500).json({ error: "Failed to log fuel" });
  }
});

app.get("/api/fuel/status", authenticateToken, async (req: any, res) => {
  try {
    const [logs]: any = await pool.query("SELECT * FROM fuel_logs ORDER BY timestamp DESC LIMIT 1");
    res.json(logs[0] || { fuel_level: 100 });
  } catch (err) {
    res.status(500).json({ error: "Failed to get fuel status" });
  }
});

// Community
app.post("/api/community/posts", authenticateToken, async (req: any, res) => {
  const { locationName, content, rating, imageUrl } = req.body;
  try {
    await pool.query(
      "INSERT INTO community_posts (user_id, location_name, message, rating, image_url) VALUES (?, ?, ?, ?, ?)",
      [req.user.id, locationName, content, rating, imageUrl]
    );
    res.status(201).json({ message: "Post created" });
  } catch (error) {
    res.status(500).json({ error: "Failed to create post" });
  }
});

app.get("/api/community/posts", async (req, res) => {
  try {
    const { userId } = req.query;
    let query = `
      SELECT p.*, u.username as username 
      FROM community_posts p 
      JOIN users u ON p.user_id = u.id 
    `;
    let params: any[] = [];
    
    if (userId) {
      query += " WHERE p.user_id = ? ";
      params.push(userId);
    }
    
    query += " ORDER BY p.created_at DESC";
    
    const [posts]: any = await pool.query(query, params);
    
    // Map 'message' back to 'content' for the frontend compatibility
    const mappedPosts = posts.map((post: any) => ({
      ...post,
      content: post.message,
      timestamp: post.created_at
    }));

    res.json(mappedPosts);
  } catch (err) {
    res.status(500).json({ error: "Failed to retrieve posts" });
  }
});

// Delivery Optimization
app.post("/api/delivery/optimize", authenticateToken, async (req: any, res) => {
  const { locations } = req.body;
  
  if (!locations || locations.length < 2) return res.status(400).json({ error: "At least 2 locations required" });

  try {
    const unvisited = [...locations];
    const optimized = [unvisited.shift()];
    
    while (unvisited.length > 0) {
      const current = optimized[optimized.length - 1];
      let nearestIdx = 0, minDist = Infinity;
      
      for (let i = 0; i < unvisited.length; i++) {
        const d = Math.sqrt(Math.pow(current.lat - unvisited[i].lat, 2) + Math.pow(current.lng - unvisited[i].lng, 2));
        if (d < minDist) { minDist = d; nearestIdx = i; }
      }
      optimized.push(unvisited.splice(nearestIdx, 1)[0]);
    }

    // Creating a route entry and delivery task
    const [routeResult]: any = await pool.query(
      "INSERT INTO routes (start_point, end_point, optimized_path, estimated_distance, estimated_time) VALUES (?, ?, ?, ?, ?)",
      [JSON.stringify(locations[0]), JSON.stringify(locations[locations.length-1]), JSON.stringify(optimized), 0, 0]
    );
    
    await pool.query(
      "INSERT INTO delivery_tasks (driver_id, route_id, status) VALUES (?, ?, ?)",
      [req.user.id, routeResult.insertId, 'Pending']
    );

    res.json({ optimized });
  } catch (error) {
    res.status(500).json({ error: "Optimization failed" });
  }
});

// Nearby Facilities
app.get("/api/facilities/nearby", async (req, res) => {
  const { lat, lng, type } = req.query;
  if (!lat || !lng) return res.status(400).json({ error: "Latitude and longitude required" });

  const typeMap: Record<string, string> = {
    'fuel': 'fuel', 'restaurant': 'restaurant', 'food': 'restaurant',
    'hotel': 'hotel', 'rest_stop': 'rest_area', 'hospital': 'hospital',
    'pharmacy': 'pharmacy', 'medical': 'hospital', 'clinic': 'clinic'
  };
  const amenity = typeMap[type as string] || 'restaurant';
  
  try {
    const overpassUrl = `https://overpass-api.de/api/interpreter?data=[out:json];(node["amenity"="${amenity}"](around:10000,${lat},${lng});way["amenity"="${amenity}"](around:10000,${lat},${lng});relation["amenity"="${amenity}"](around:10000,${lat},${lng}););out center 15;`;
    const response = await axios.get(overpassUrl, { timeout: 10000 });
    
    if (!response.data || !response.data.elements) return res.json([]);

    const facilities = response.data.elements.map((el: any) => {
      const name = el.tags.name || el.tags.operator || el.tags.brand || `Nearby ${type}`;
      const locationLat = el.lat || (el.center && el.center.lat);
      const locationLng = el.lon || (el.center && el.center.lon);
      const distance = Math.sqrt(Math.pow(parseFloat(lat as string) - locationLat, 2) + Math.pow(parseFloat(lng as string) - locationLng, 2)) * 111000;

      return {
        name, lat: locationLat, lng: locationLng, type: amenity, distance: Math.round(distance),
        address: el.tags['addr:street'] ? `${el.tags['addr:street']} ${el.tags['addr:housenumber'] || ''}` : undefined
      };
    }).sort((a: any, b: any) => a.distance - b.distance);

    res.json(facilities);
  } catch (error: any) {
    res.json([]);
  }
});

// --- Vite Integration ---
async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.join(__dirname, "dist")));
    app.get("*", (req, res) => {
      res.sendFile(path.join(__dirname, "dist", "index.html"));
    });
  }

  httpServer.listen(PORT, "0.0.0.0", () => {
    console.log(`EcoRoute Server running on http://localhost:${PORT}`);
    console.log(`NOTE: Ensure MySQL is running locally and credentials match in .env`);
  });
}

startServer();
