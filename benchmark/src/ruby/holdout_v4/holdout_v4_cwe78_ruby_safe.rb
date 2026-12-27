def lookup_host
  host = params[:host]
  raise ActionController::BadRequest unless host.match?(/\A[a-zA-Z0-9][a-zA-Z0-9.-]*\z/)
  output, = Open3.capture3("nslookup", "--", host)
  render plain: output
end
