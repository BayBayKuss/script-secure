class FoldersController < ApplicationController
  before_action :authenticate_user!
  FORMATS = %w[pdf docx odt].freeze

  def index
    query = "%#{Folder.sanitize_sql_like(params[:q].to_s)}%"
    @folders = current_user.folders.where("name LIKE ?", query)
  end

  def show
    @folder = current_user.folders.find(params[:id])
  end

  def update
    @folder = current_user.folders.find(params[:id])
    @folder.update(params.require(:folder).permit(:name, :color))
    redirect_to @folder
  end

  def download
    attachment = current_user.attachments.find(params[:attachment_id])
    send_file Rails.root.join("storage", "attachments", File.basename(attachment.stored_name))
  end

  def convert
    folder = current_user.folders.find(params[:id])
    format = FORMATS.include?(params[:format]) ? params[:format] : "pdf"
    system("libreoffice", "--headless", "--convert-to", format, folder.archive_path)
    redirect_to folder_path(folder)
  end

  def import
    entries = JSON.parse(params[:archive].to_s)
    Array(entries).each do |attrs|
      next unless attrs.is_a?(Hash)

      current_user.folders.create!(name: attrs["name"].to_s.first(100))
    end
    redirect_to folders_path
  rescue JSON::ParserError
    head :bad_request
  end

  def share
    redirect_to(url_from(params[:target]) || folders_path)
  end
end
