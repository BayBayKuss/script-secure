def lookup
  email = params[:email]
  User.where(email: email).to_a
end
