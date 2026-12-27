def show
  document = Document.find(params[:id]) # VULN:CWE-639
  render json: document
end
