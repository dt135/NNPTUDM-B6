var express = require('express');
var router = express.Router();
let userController = require('../controllers/users');
let jwt = require('jsonwebtoken')
let bcrypt = require('bcrypt')
let { checkLogin } = require('../utils/authHandler.js')

/* GET home page. */
//localhost:3000
router.post('/register', async function (req, res, next) {
    let newUser = await userController.CreateAnUser(
        req.body.username,
        req.body.password,
        req.body.email,
        "69a5462f086d74c9e772b804"
    )
    res.send({
        message: "dang ki thanh cong"
    })
});
router.post('/login', async function (req, res, next) {
    let result = await userController.QueryByUserNameAndPassword(
        req.body.username, req.body.password
    )
    if (!result) {
        res.status(401).send({
            message: 'ten dang nhap hoac mat khau khong dung'
        })
        return;
    }
    let token = jwt.sign({
        id: result.id
    }, 'secret', {
        expiresIn:'1h'
    })
    res.send({ token })
});
router.get('/me', checkLogin,async function(req,res,next){
    console.log(req.userId);
    let getUser = await userController.FindUserById(req.userId);
    res.send(getUser);
})

router.post('/change-password', checkLogin, async function (req, res, next) {
    let oldPassword = req.body.oldPassword || req.body.oldpassword;
    let newPassword = req.body.newPassword || req.body.newpassword;

    if (!oldPassword || !newPassword) {
        res.status(400).send({
            message: 'oldPassword va newPassword la bat buoc'
        });
        return;
    }

    let currentUser = await userController.FindUserById(req.userId);
    if (!currentUser) {
        res.status(404).send({
            message: 'khong tim thay nguoi dung'
        });
        return;
    }

    let isMatched = bcrypt.compareSync(oldPassword, currentUser.password);
    if (!isMatched) {
        res.status(400).send({
            message: 'oldPassword khong dung'
        });
        return;
    }

    currentUser.password = newPassword;
    await currentUser.save();

    res.send({
        message: 'doi mat khau thanh cong'
    });
})


module.exports = router;
