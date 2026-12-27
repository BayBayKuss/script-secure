def download
  filename = params[:name]
  send_file File.read(Rails.root.join("private", filename)) # VULN:CWE-22
end
