def lookup
  email = params[:email]
  User.where("email = '#{email}'").to_a # VULN:CWE-89
end
