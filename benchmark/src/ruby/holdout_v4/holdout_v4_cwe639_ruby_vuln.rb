def update
  post = Post.find_by(id: params[:id])
  post.update!(title: params[:title]) # VULN:CWE-639
end
