def ping
  host = params[:host]
  raise ActionController::BadRequest unless host.match?(/\A[a-zA-Z0-9][a-zA-Z0-9.-]*\z/)
  system("ping", "-c", "1", "--", host)
end
