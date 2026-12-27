def update
  post = current_user.posts.find_by(id: params[:id])
  post&.update!(title: params[:title])
end
