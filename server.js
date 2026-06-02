const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const axios = require('axios');
const xss = require('xss');
const validator = require('validator');
const xml2js = require('xml2js');
const { DateFormat } = require('intl'); // ถ้าคุณใช้ intl package
const app = express();
const loginRateLimiter = require('./Rate_Limiter/LimitTime_Login');
const GenerateTokens = require('./Jwt_Tokens/Tokens_Generator');
const VerifyTokens = require('./Jwt_Tokens/Tokens_Verification');
// app.set('trust proxy', true);

require('dotenv').config();
const cors = require('cors')

const db = mysql.createConnection(
  {
    host: process.env.DATABASE_HOST,
    user: process.env.DATABASE_USER,
    password: process.env.DATABASE_PASS,
    database: process.env.DATABASE_NAME,
  }
);

db.connect();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cors())

const saltRounds = 14;

//////////////////////////////////TEST API///////////////////////////////////////
// //TEST ENCRYPT
// app.post('/api/test/encrypt', async (req, res) => {
//     const {password} = req.body;
//     const NewPassword = await bcrypt.hash(password, saltRounds);
//     res.send({ message: NewPassword ,status: true });
// });

// //TEST DECRYPT
// app.post('/api/test/decrypt', async (req, res) => {
//     const {password, hash} = req.body;
//     const isCorrect = await bcrypt.compare(password, hash);
//     if (isCorrect) {
//         res.send({ message: "รหัสผ่านถูกต้อง",status: true });
//     }else{
//         res.send({ message: "รหัสผ่านไม่ถูกต้อง",status: false });
//     }
// });

//////////////////////////////////Tokens API///////////////////////////////////////
//Verify Tokens API
app.post('/api/VerifyToken', VerifyTokens, function (req, res) {
  const isSuccess = req.employee_decoded;
  if (isSuccess) {
    res.send({
      Employee_ID: req.employee_decoded.Employee_ID,
      Employee_Username: req.employee_decoded.Employee_Username,
      EmployeeType_ID: req.employee_decoded.EmployeeType_ID,
      status: true
    });
  } else {
    res.send({ status: false });
  }
});

//////////////////////////////////Login API///////////////////////////////////////
//API Login
app.post('/api/login', loginRateLimiter, async (req, res) => {
  let { Employee_Username, Employee_Password } = req.body;

  if (!Employee_Username || !Employee_Password ||
    typeof Employee_Username !== 'string' || typeof Employee_Password !== 'string') {
    return res.send({ message: 'Please fill in the correct parameters as required.', status: false });
  }

  Employee_Username = xss(validator.escape(Employee_Username));
  Employee_Password = xss(validator.escape(Employee_Password));

  const sql_check_username = "SELECT COUNT(*) AS count FROM employee WHERE Employee_Username = ? AND Employee_IsActive = 1";
  db.query(sql_check_username, [Employee_Username], async (err, result) => {
    if (err) { return res.status(500).send({ message: 'An error occurred on the server.', status: false }); }

    if (result[0].count > 0) {
      const sql_get_password = "SELECT Employee_Password FROM employee WHERE Employee_Username = ? AND Employee_IsActive = 1";
      db.query(sql_get_password, [Employee_Username], async (err, result) => {
        if (err) { return res.status(500).send({ message: 'An error occurred on the server.', status: false }); }

        const isCorrect = await bcrypt.compare(Employee_Password, result[0].Employee_Password);
        if (isCorrect) {
          const sql = "SELECT * FROM employee WHERE Employee_Username = ? AND Employee_IsActive = 1";
          db.query(sql, [Employee_Username], async (err, result) => {
            if (err) { return res.status(500).send({ message: 'An error occurred on the server.', status: false }); }
            const results = result[0];

            const sql_insert_timestamp = "INSERT INTO employeetimestamp (Employee_ID)VALUES(?)";
            db.query(sql_insert_timestamp, [results.Employee_ID], async (err, result) => {
              if (err) { return res.status(500).send({ message: 'Unable to record time', status: false }); }
              const employee = {};
              const Tokens = GenerateTokens(results.Employee_ID, results.Employee_Username, results.EmployeeType_ID);
              employee['token'] = Tokens;
              employee['message'] = "The password is correct."
              employee['status'] = true
              res.send(employee);
            });
          });
        } else {
          res.send({ message: "The password is incorrect.", status: false });
        }
      });
    } else {
      res.send({ message: "The password is incorrect.", status: false });
    }
  });
});

//API Add Admin
app.post('/api/admin-add', VerifyTokens, async (req, res) => {
  let { Employee_ID, Employee_Username, Employee_Email, Employee_Password,
    Employee_FirstName, Employee_LastName, Employee_Phone, EmployeeType_ID } = req.body;

  if (!Employee_ID || !Employee_Username || !Employee_Email || !Employee_Password ||
    !Employee_FirstName || !Employee_LastName || !Employee_Phone || !EmployeeType_ID ||
    typeof Employee_ID !== "string" || typeof Employee_Username !== "string" || typeof Employee_Email !== "string"
    || typeof Employee_Password !== "string" || typeof Employee_FirstName !== "string" || typeof Employee_LastName !== "string"
    || typeof Employee_Phone !== "string" || typeof EmployeeType_ID !== "string") {
    return res.send({ message: 'Information is required.', status: false });
  }

  if (req.employee_decoded.EmployeeType_ID != 2) {
    return res.send({ message: 'You do not have permission to do this item.', status: false });
  }

  Employee_ID = xss(validator.escape(Employee_ID))
  Employee_Username = xss(validator.escape(Employee_Username))
  Employee_Email = xss(validator.normalizeEmail(Employee_Email))
  Employee_Password = xss(validator.escape(Employee_Password))
  Employee_FirstName = xss(validator.escape(Employee_FirstName))
  Employee_LastName = xss(validator.escape(Employee_LastName))
  Employee_Phone = xss(validator.escape(Employee_Phone))
  EmployeeType_ID = xss(validator.escape(EmployeeType_ID))

  const sql_check_username = "SELECT COUNT(*) AS count FROM employee WHERE Employee_ID = ?" +
    " OR Employee_Username = ? OR Employee_Email = ?";

  db.query(sql_check_username, [Employee_ID, Employee_Username, Employee_Email], async (err, result) => {
    if (err) { return res.status(500).send({ message: 'An error occurred on the server.', status: false }); }

    if (result[0].count > 0) {
      return res.send({ message: "This username is already in the system.", status: false });
    } else {
      const NewPassword = await bcrypt.hash(Employee_Password, saltRounds);
      const sql = "INSERT INTO employee (Employee_ID, Employee_Username, Employee_Email," +
        " Employee_Password, Employee_FirstName, Employee_LastName, Employee_Phone, EmployeeType_ID)" +
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
      db.query(sql, [Employee_ID, Employee_Username, Employee_Email, NewPassword, Employee_FirstName,
        Employee_LastName, Employee_Phone, EmployeeType_ID], (err, result) => {
          if (err) { return res.status(500).send({ message: 'An error occurred on the server.', status: false }); }

          if (result.affectedRows === 0) {
            return res.send({ message: "Unable to register.", status: false });
          } else {
            res.send({ message: "Registration has been completed successfully.", status: true });
          }
        });
    }
  });
});

//////////////////////////////////UPDATE API///////////////////////////////////////
//API UPDATE EMPLOYEE BY ID
app.put('/api/update-employee/:id', VerifyTokens, async (req, res) => {
  const { id } = req.params;
  let { Employee_Email, Employee_FirstName, Employee_LastName, Employee_Phone, EmployeeType_ID } = req.body;

  if (!id || typeof id !== 'string') {
    return res.send({ message: "Must have ID", status: false });
  }

  if (!Employee_Email || !Employee_FirstName || !Employee_LastName || !Employee_Phone || !EmployeeType_ID ||
    typeof Employee_Email !== "string" || typeof Employee_FirstName !== "string" || typeof Employee_LastName !== "string") {
    return res.send({ message: "Information is required.", status: false });
  }

  if (Employee_Phone !== undefined && typeof Employee_Phone === "number") {
    Employee_Phone = Employee_Phone.toString();
  }

  if (EmployeeType_ID !== undefined && typeof EmployeeType_ID === "number") {
    EmployeeType_ID = EmployeeType_ID.toString();
  }

  Employee_Email = xss(validator.escape(Employee_Email))
  Employee_FirstName = xss(validator.escape(Employee_FirstName))
  Employee_LastName = xss(validator.escape(Employee_LastName))
  Employee_Phone = Employee_Phone ? xss(validator.escape(Employee_Phone)) : Employee_Phone;
  EmployeeType_ID = EmployeeType_ID ? xss(validator.escape(EmployeeType_ID)) : EmployeeType_ID;

  if (req.employee_decoded.EmployeeType_ID != 2) {
    return res.send({ message: 'You do not have permission to do this item.', status: false });
  }

  const sql_check_id = "SELECT COUNT(*) AS count FROM employee WHERE Employee_ID = ?";
  db.query(sql_check_id, [id], async (err, result) => {
    if (err) { return res.status(500).send({ message: 'An error occurred on the server.', status: false }); }

    if (result[0].count > 0) {
      const sql = `UPDATE employee SET Employee_Email = ?, Employee_FirstName = ?, 
      Employee_LastName = ?, Employee_Phone = ?, EmployeeType_ID = ? WHERE Employee_ID = ?`

      db.query(sql, [Employee_Email, Employee_FirstName, Employee_LastName,
        Employee_Phone, EmployeeType_ID, id], async (err, result) => {
          if (err) { return res.status(500).send({ message: 'An error occurred on the server.', status: false }); }

          if (result.affectedRows > 0) {
            res.send({ message: "Update successfully.", status: true });
          } else {
            res.send({ message: "Update failed.", status: false });
          }
        });
    } else {
      res.send({ message: "User not found.", status: false });
    }
  });
});

//////////////////////////////////GET API///////////////////////////////////////
//API GET EMPLOYEE DATA BY ID
app.get('/api/get-employee/:id', VerifyTokens, async (req, res) => {
  const { id } = req.params;
  if (!id || typeof id !== 'string') {
    return res.status(404).send({ message: "Must have ID", status: false });
  }

  if (req.employee_decoded.Employee_ID != id) {
    return res.status(404).send({ message: 'You do not have permission to do this item.', status: false });
  }

  const sql = `SELECT e.Employee_ID, e.Employee_Username, e.Employee_Email, 
  e.Employee_FirstName, e.Employee_LastName, e.Employee_Phone, e.Employee_RegisDate, et.EmployeeType_Name 
  FROM (employee e INNER JOIN employeetype et ON e.EmployeeType_ID = et.EmployeeType_ID) WHERE e.Employee_ID = ?`
  db.query(sql, [id], (err, results) => {
    if (err) {
      return res.status(500).send({ message: 'An error occurred on the server.', status: false });
    }
    if (results.length > 0) {
      const EmployeeData = results[0];
      EmployeeData['message'] = "The transaction was completed successfully.";
      EmployeeData['status'] = true;
      res.send(EmployeeData);
    } else {
      res.status(404).send({ message: "User not found.", status: false });
    }
  });
});

//API GET EMPLOYEE DATA BY ADMIN
app.get('/api/admin/get-employee', VerifyTokens, async (req, res) => {
  if (req.employee_decoded.EmployeeType_ID != 2) {
    return res.send({ message: 'You do not have permission to do this item.', status: false });
  }

  const sql = `SELECT e.Employee_ID, e.Employee_Username, e.Employee_Email, 
  e.Employee_FirstName, e.Employee_LastName, e.Employee_Phone, e.Employee_RegisDate, et.EmployeeType_Name 
  FROM (employee e INNER JOIN employeetype et ON e.EmployeeType_ID = et.EmployeeType_ID)`
  db.query(sql, (err, results) => {
    if (err) {
      return res.status(500).send({ message: 'An error occurred on the server.', status: false });
    }
    if (results.length > 0) {
      const EmployeeData = results;
      res.send(EmployeeData);
    } else {
      res.status(404).send({ message: "User not found.", status: false });
    }
  });
});

//API GET TIMESTAMP DATA BY EMPLOYEE ID
app.get('/api/get-timestamp-employee/:id', VerifyTokens, async (req, res) => {
  const { id } = req.params;
  if (!id || typeof id !== 'string') {
    return res.status(404).send({ message: "Must have ID.", status: false });
  }

  if (req.employee_decoded.EmployeeType_ID != 2) {
    return res.send({ message: 'You do not have permission to do this item.', status: false });
  }

  const sql = `SELECT etm.EmployeeTimestamp_ID,e.Employee_ID,e.Employee_Username,
  e.Employee_FirstName,e.Employee_LastName,etm.EmployeeTimestamp_RegisDate,et.EmployeeType_Name 
  FROM ((employee e INNER JOIN employeetimestamp etm ON e.Employee_ID = etm.Employee_ID)
  INNER JOIN employeetype et ON e.EmployeeType_ID = et.EmployeeType_ID)WHERE e.Employee_ID = ?
  ORDER BY etm.EmployeeTimestamp_RegisDate DESC`
  db.query(sql, [id], (err, results) => {
    if (err) {
      return res.status(500).send({ message: 'An error occurred on the server.', status: false });
    }
    if (results.length > 0) {
      const TimeStampData = results;
      res.send(TimeStampData);
    } else {
      res.status(404).send({ message: "User not found", status: false });
    }
  });
});

//API GET TOP Employee ID Top 1
app.get('/api/get-top-employee-1', VerifyTokens, async (req, res) => {
  if (req.employee_decoded.EmployeeType_ID != 2) {
    return res.send({ message: 'You do not have permission to do this item.', status: false });
  }

  const sql = `SELECT Employee_ID FROM employee ORDER BY Employee_ID DESC LIMIT 1`
  db.query(sql, (err, results) => {
    if (err) {
      return res.status(500).send({ message: 'An error occurred on the server.', status: false });
    }
    if (results.length > 0) {
      const EmployeeIdData = results[0];
      EmployeeIdData['message'] = "Successfully.";
      EmployeeIdData['status'] = true;
      res.send(EmployeeIdData);
    } else {
      res.status(404).send({ message: "Data not found.", status: false });
    }
  });
});

//API GET EmployeeType 
app.get('/api/get-employeetype', VerifyTokens, async (req, res) => {
  if (req.employee_decoded.EmployeeType_ID != 2) {
    return res.send({ message: 'You do not have permission to do this item.', status: false });
  }

  const sql = `SELECT * FROM employeetype ORDER BY EmployeeType_ID ASC`
  db.query(sql, (err, results) => {
    if (err) {
      return res.status(500).send({ message: 'An error occurred on the server.', status: false });
    }
    if (results.length > 0) {
      const EmployeeTypeData = results;
      res.send(EmployeeTypeData);
    } else {
      res.status(404).send({ message: "User not found", status: false });
    }
  });
});

//API GET ALL TIMESTAMP DATA
app.get('/api/get-timestamp-employee', VerifyTokens, async (req, res) => {
  if (req.employee_decoded.EmployeeType_ID != 2) {
    return res.send({ message: 'You do not have permission to do this item.', status: false });
  }

  const sql = `SELECT etm.EmployeeTimestamp_ID,e.Employee_ID,e.Employee_Username,e.Employee_FirstName,
  e.Employee_LastName,etm.EmployeeTimestamp_RegisDate,et.EmployeeType_Name FROM ((employee e INNER JOIN 
  employeetimestamp etm ON e.Employee_ID = etm.Employee_ID)INNER JOIN employeetype et ON e.EmployeeType_ID = 
  et.EmployeeType_ID)ORDER BY etm.EmployeeTimestamp_RegisDate DESC`
  db.query(sql, (err, results) => {
    if (err) {
      return res.status(500).send({ message: 'An error occurred on the server.', status: false });
    }
    if (results.length > 0) {
      const TimeStampData = results;
      res.send(TimeStampData);
    } else {
      res.status(404).send({ message: "User not found", status: false });
    }
  });
});

//////////////////////////////////Predictions INFORMATION///////////////////////////////////////
//API GET Data Predictions
app.post('/api/get-top-predictions-1', async (req, res) => {
  let { areaTH, areaEN } = req.body;
  if (!areaTH || typeof areaTH !== 'string' || !areaEN || typeof areaEN !== 'string') {
    return res.status(400).send({
      message: 'Both areaTH and areaEN are required and should be strings.',
      status: false
    });
  }

  const enParts = areaEN.split(',').map(part => part.trim());
  areaEN = enParts.pop();

  if (areaEN === 'Bangkok') {
    areaTH = 'กรุงเทพมหานคร';
  } else {
    const areaParts = areaTH.split(',').map(part => part.trim());
    const areaJParts = areaParts.pop();
    areaTH = areaJParts.replace(/^จ\.\s*/, '');
  }

  const sql = `
    SELECT pd.*, pv.Province_Name 
    FROM predictions pd 
    INNER JOIN province pv ON pv.Province_ID = pd.Province_ID 
    WHERE pv.Province_Name = ? 
    ORDER BY pd.created_at DESC 
    LIMIT 1;
  `;

  db.query(sql, [areaTH], (err, result) => {
    if (err) {
      console.error('Database Error:', err);
      return res.status(500).send({
        message: 'An internal server error occurred.',
        status: false
      });
    }

    if (result.length > 0) {
      const createdAt = result[0].created_at;
      const formattedDate = new Date(createdAt).toLocaleDateString('th-TH', {
        day: '2-digit',
        month: 'long',
        year: 'numeric',
      });

      const predictionData = {
        ...result[0],
        created_at: formattedDate,
        message: 'Successfully retrieved data.',
        status: true
      };
      res.send(predictionData);
    } else {
      res.status(404).send({
        message: 'No prediction data found for the specified area.',
        status: false
      });
    }
  });
});

//////////////////////////////////Air4thai INFORMATION///////////////////////////////////////
//API GET Data Air4thai
app.get('/api/get-air4thai', async (req, res) => {
  try {
    const response = await axios.get('http://air4thai.pcd.go.th/services/getNewAQI_JSON.php');
    if (response.data) {
      res.send(response.data);
    } else {
      res.status(404).send({ message: 'No data found', status: false });
    }
  } catch (error) {
    console.error(error);
    res.status(500).send({ message: 'An error occurred while fetching data.', status: false });
  }
});

//API GET Data Air4thai by areaTH
app.post('/api/get-air4thai-area', async (req, res) => {
  const { areaTH } = req.body;
  if (typeof areaTH !== 'string') {
    return res.status(400).send({ message: 'areaTH should be a string', status: false });
  }
  if (!areaTH) {
    return res.status(400).send({ message: 'areaTH is required', status: false });
  }
  try {
    const response = await axios.get('http://air4thai.pcd.go.th/services/getNewAQI_JSON.php');
    if (response.data && response.data.stations) {
      const station = response.data.stations.find(station => station.areaTH === areaTH);
      if (station) {
        res.send(station);
      } else {
        res.status(404).send({ message: `No station found for area: ${areaTH}`, status: false });
      }
    } else {
      res.status(404).send({ message: 'No data found', status: false });
    }
  } catch (error) {
    console.error(error);
    res.status(500).send({ message: 'An error occurred while fetching data.', status: false });
  }
});

//API GET Data Air4thai by stationID
app.post('/api/get-air4thai-station-id', async (req, res) => {
  const { stationID } = req.body;
  if (typeof stationID !== 'string') {
    return res.status(400).send({ message: 'stationID should be a string', status: false });
  }
  if (!stationID) {
    return res.status(400).send({ message: 'stationID is required', status: false });
  }
  try {
    const response = await axios.get('http://air4thai.pcd.go.th/services/getNewAQI_JSON.php');
    if (response.data && response.data.stations) {
      const station = response.data.stations.find(station => station.stationID === stationID);
      if (station) {
        res.send(station);
      } else {
        res.status(404).send({ message: `No station found for area: ${stationID}`, status: false });
      }
    } else {
      res.status(404).send({ message: 'No data found', status: false });
    }
  } catch (error) {
    console.error(error);
    res.status(500).send({ message: 'An error occurred while fetching data.', status: false });
  }
});

// API Check Air4thai Distance between 2 points by my location and station
app.post('/api/set-distance-air4thai-area', async (req, res) => {
  let { mylong, mylat } = req.body;
  mylong = parseFloat(mylong);
  mylat = parseFloat(mylat);

  if (!mylong || !mylat) {
    return res.status(400).send({ message: 'mylong and mylat are required', status: false });
  }

  if (isNaN(mylong) || isNaN(mylat)) {
    return res.status(400).send({ message: 'mylong and mylat should be a valid number', status: false });
  }

  try {
    const response = await axios.get('http://air4thai.pcd.go.th/services/getNewAQI_JSON.php');

    if (response.data && response.data.stations) {
      let nearestStation = null;
      let minDistance = Infinity;

      const calculateDistance = (lat1, lon1, lat2, lon2) => {
        const R = 6371;
        const dLat = (lat2 - lat1) * (Math.PI / 180);
        const dLon = (lon2 - lon1) * (Math.PI / 180);
        const a = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
          Math.cos(lat1 * (Math.PI / 180)) * Math.cos(lat2 * (Math.PI / 180)) *
          Math.sin(dLon / 2) * Math.sin(dLon / 2);
        const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
        return R * c;
      };

      response.data.stations.forEach(station => {
        const stationLat = parseFloat(station.lat);
        const stationLon = parseFloat(station.long);
        const distance = calculateDistance(mylat, mylong, stationLat, stationLon);

        if (distance < minDistance) {
          minDistance = distance;
          nearestStation = station;
        }
      });

      if (nearestStation) {
        res.send({
          message: 'Nearest station found',
          station: nearestStation,
          distance: minDistance
        });
      } else {
        res.status(404).send({ message: 'No stations found', status: false });
      }
    } else {
      res.status(404).send({ message: 'No data found from Air4Thai API', status: false });
    }
  } catch (error) {
    console.error(error);
    res.status(500).send({ message: 'An error occurred while fetching data.', status: false });
  }
});

//////////////////////////////////Weather INFORMATION///////////////////////////////////////
//API GET Data Weather
app.get('/api/get-weather', async (req, res) => {
  try {
    const response = await axios.get('https://data.tmd.go.th/api/Weather3Hours/V2/?uid=api&ukey=api12345');
    if (response.data) {
      xml2js.parseString(response.data, { trim: true, explicitArray: false }, (err, result) => {
        if (err) {
          return res.status(500).send({ message: 'Error parsing XML to JSON', status: false });
        }

        const filteredResult = {
          Stations: {
            Station: result.Weather3Hours.Stations.Station.map(station => {
              return {
                WmoStationNumber: station.WmoStationNumber,
                StationNameThai: station.StationNameThai,
                StationNameEnglish: station.StationNameEnglish,
                Province: station.Province,
                Latitude: station.Latitude,
                Longitude: station.Longitude,
                Observation: {
                  AirTemperature: station.Observation.AirTemperature,
                  RelativeHumidity: station.Observation.RelativeHumidity,
                  WindDirection: station.Observation.WindDirection,
                  WindSpeed: station.Observation.WindSpeed,
                  Rainfall: station.Observation.Rainfall,
                }
              };
            })
          }
        };
        res.send(filteredResult);
      });
    } else {
      res.status(404).send({ message: 'No data found', status: false });
    }
  } catch (error) {
    console.error(error);
    res.status(500).send({ message: 'An error occurred while fetching data.', status: false });
  }
});

// API Check Weather Distance between 2 points by my location and station
app.post('/api/set-distance-weather-area', async (req, res) => {
  let { mylong, mylat } = req.body;
  mylong = parseFloat(mylong);
  mylat = parseFloat(mylat);

  if (mylong === undefined || mylat === undefined || isNaN(mylong) || isNaN(mylat)) {
    return res.status(400).send({ message: 'mylong and mylat should be valid numbers', status: false });
  }

  try {
    const response = await axios.get('https://data.tmd.go.th/api/Weather3Hours/V2/?uid=api&ukey=api12345');

    if (response.data) {
      xml2js.parseString(response.data, { trim: true, explicitArray: false }, (err, result) => {
        if (err) {
          return res.status(500).send({ message: 'Error parsing XML to JSON', status: false });
        }

        const stations = result.Weather3Hours.Stations.Station;

        let nearestStation = null;
        let minDistance = Infinity;

        const calculateDistance = (lat1, lon1, lat2, lon2) => {
          const R = 6371;
          const dLat = (lat2 - lat1) * (Math.PI / 180);
          const dLon = (lon2 - lon1) * (Math.PI / 180);
          const a = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
            Math.cos(lat1 * (Math.PI / 180)) * Math.cos(lat2 * (Math.PI / 180)) *
            Math.sin(dLon / 2) * Math.sin(dLon / 2);
          const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
          return R * c;
        };

        stations.forEach(station => {
          const stationLat = parseFloat(station.Latitude._);
          const stationLon = parseFloat(station.Longitude._);
          const distance = calculateDistance(mylat, mylong, stationLat, stationLon);

          if (distance < minDistance) {
            minDistance = distance;
            nearestStation = station;
          }
        });

        if (nearestStation) {
          res.send({
            message: 'Nearest station found',
            station: {
              WmoStationNumber: nearestStation.WmoStationNumber,
              StationNameThai: nearestStation.StationNameThai,
              StationNameEnglish: nearestStation.StationNameEnglish,
              Province: nearestStation.Province,
              Latitude: nearestStation.Latitude,
              Longitude: nearestStation.Longitude,
              Distance: minDistance,
              Observation: {
                AirTemperature: nearestStation.Observation.AirTemperature,
                RelativeHumidity: nearestStation.Observation.RelativeHumidity,
                Rainfall: nearestStation.Observation.Rainfall,
              }
            }
          });
        } else {
          res.status(404).send({ message: 'No stations found', status: false });
        }
      });
    } else {
      res.status(404).send({ message: 'No data found from Weather API', status: false });
    }
  } catch (error) {
    console.error(error);
    res.status(500).send({ message: 'An error occurred while fetching data.', status: false });
  }
});

/////////////////////////////////////////////////////////////////////////

app.listen(process.env.SERVER_PORT, () => {
  console.log(`Example app listening on port ${process.env.SERVER_PORT}`)
});