class ProfileController < ApplicationController
  def show
    @bio = params[:bio]
    render html: "<section>#{@bio}</section>".html_safe # VULN:CWE-79
  end
end
