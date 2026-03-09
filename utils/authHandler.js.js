let jwt = require('jsonwebtoken')
let userModel = require('../schemas/users')

module.exports = {
    checkLogin: async function (req, res, next) {
        try {
            let token = req.headers.authorization;
            if (!token || !token.startsWith("Bearer ")) {
                res.status(403).send("ban chua dang nhap")
                return;
            }

            token = token.split(' ')[1];
            let result = jwt.verify(token, 'secret');
            if (!result || !result.id) {
                res.status(403).send("ban chua dang nhap")
                return;
            }

            let currentUser = await userModel.findOne({
                _id: result.id,
                isDeleted: false
            }).populate({
                path: 'role',
                select: 'name'
            });

            if (!currentUser || !currentUser.role || !currentUser.role.name) {
                res.status(403).send("ban chua dang nhap")
                return;
            }

            req.userId = currentUser._id.toString();
            req.currentUser = currentUser;
            req.currentRole = currentUser.role.name.toLowerCase();
            next();
        } catch (error) {
            res.status(403).send("ban chua dang nhap")
        }
    },
    allowRoles: function (roles) {
        let allowedRoles = (roles || []).map(function (item) {
            return String(item).toLowerCase();
        });

        return function (req, res, next) {
            if (!req.currentRole) {
                res.status(403).send("ban khong co quyen truy cap")
                return;
            }

            if (!allowedRoles.includes(req.currentRole)) {
                res.status(403).send("ban khong co quyen truy cap")
                return;
            }

            next();
        }
    }
}
