def search
  email = params[:email]
  User.where("email = ?", email)
end
