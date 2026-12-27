class CommentController < ApplicationController
  def show
    safe_comment = ERB::Util.html_escape(params[:comment])
    render html: "<blockquote>#{safe_comment}</blockquote>".html_safe
  end
end
