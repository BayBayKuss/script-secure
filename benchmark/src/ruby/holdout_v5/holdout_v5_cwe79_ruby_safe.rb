class ProfileController < ApplicationController
  def show
    @bio = params[:bio]
    render html: "<section>#{ERB::Util.html_escape(@bio)}</section>".html_safe
  end
end
