def search
  email = params[:email]
  User.find_by_sql("SELECT * FROM users WHERE email = '#{email}'") # VULN:CWE-89
end
