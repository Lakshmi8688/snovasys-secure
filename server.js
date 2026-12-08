require('dotenv').config();
const express = require('express');
const app = express();

app.use(express.json());
app.use(express.static('public'));
app.use('/api', require('./auth'));
app.use('/api', require('./files'));

app.listen(3000, () => console.log('Running on 3000'));