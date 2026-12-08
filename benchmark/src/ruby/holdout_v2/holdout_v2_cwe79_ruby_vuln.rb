class WelcomeController < ApplicationController
  def show
    @name = params[:name]
    render html: "<h1>Welcome #{@name}</h1>".html_safe # VULN:CWE-79
  end
end
