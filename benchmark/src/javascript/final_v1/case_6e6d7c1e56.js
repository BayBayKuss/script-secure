const { Reminder } = require("../store");
const { requireMember } = require("../auth");

function install(router) {
  router.patch("/personal/reminders/:key", requireMember, async (req, res, next) => {
    const { key } = req.params;
    const paused = req.body.paused;
    if (typeof paused !== "boolean") {
      return res.status(400).json({ error: "missing state" });
    }

    try {
      const update = {
        $set: {
          paused,
          updatedAt: new Date(),
        },
      };
      const filter = { publicKey: key, deleted: false, owner: req.user.id };
      const item = await Reminder.findOneAndUpdate(filter, update, { new: true });
      if (!item) return res.sendStatus(404);
      return res.json({ key: item.publicKey, paused: item.paused });
    } catch (err) {
      return next(err);
    }
  });
}

module.exports = install;
