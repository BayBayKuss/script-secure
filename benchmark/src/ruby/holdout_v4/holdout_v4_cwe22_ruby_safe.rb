def preview
  root = File.realpath(Rails.root.join("storage"))
  path = File.realpath(File.join(root, params[:file]))
  raise ActionController::BadRequest unless path.to_s.start_with?(root.to_s + File::SEPARATOR)
  render plain: File.read(path)
end
