def ping
  host = params[:host]
  system("ping -c 1 #{host}") # VULN:CWE-78
end
