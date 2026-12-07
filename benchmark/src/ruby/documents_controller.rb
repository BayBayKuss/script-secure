class DocumentsController < ApplicationController
  before_action :authenticate_user!

  def index
    @documents = Document.where("owner_id = #{current_user.id} AND title LIKE '%#{params[:q]}%'") # VULN:CWE-89
  end

  def show
    @document = Document.find(params[:id]) # VULN:CWE-639
  end

  def update
    @document = current_user.documents.find(params[:id])
    @document.update(params.require(:document).permit!) # VULN:CWE-915
    redirect_to @document
  end

  def download
    send_file Rails.root.join("storage", "documents", params[:path]) # VULN:CWE-22
  end

  def convert
    document = current_user.documents.find(params[:id])
    system("libreoffice --headless --convert-to #{params[:format]} #{document.file_path}") # VULN:CWE-78
    redirect_to document_path(document)
  end

  def import
    entries = Marshal.load(Base64.decode64(params[:archive].to_s)) # VULN:CWE-502
    entries.each { |attrs| current_user.documents.create!(title: attrs[:title], body: attrs[:body]) }
    redirect_to documents_path
  end

  def share
    redirect_to params[:target], allow_other_host: true # VULN:CWE-601
  end
end
