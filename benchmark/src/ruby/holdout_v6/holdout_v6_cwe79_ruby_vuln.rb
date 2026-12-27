class CommentController < ApplicationController
  def show
    render html: "<blockquote>#{raw(params[:comment])}</blockquote>".html_safe # VULN:CWE-79
  end
end
