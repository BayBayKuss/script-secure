def show
  document = current_user.documents.find(params[:id])
  render json: document
end
