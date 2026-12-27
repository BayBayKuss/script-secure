def download
  root = File.realpath(File.join(Rails.root, "private"))
  path = File.realpath(File.join(root, params[:name]))
  raise ActionController::BadRequest unless path.start_with?(root + File::SEPARATOR)
  send_file File.read(path)
end
