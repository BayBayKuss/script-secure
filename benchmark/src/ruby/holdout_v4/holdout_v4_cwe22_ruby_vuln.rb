def preview
  path = File.join(Rails.root, "storage", params[:file])
  render plain: File.read(path) # VULN:CWE-22
end
