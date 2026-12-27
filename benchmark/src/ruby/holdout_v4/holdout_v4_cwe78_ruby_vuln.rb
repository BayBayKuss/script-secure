def lookup_host
  output = IO.popen("nslookup #{params[:host]}", &:read) # VULN:CWE-78
  render plain: output
end
