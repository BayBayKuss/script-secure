class WelcomeController < ApplicationController
  def show
    @name = params[:name]
    render :show # ERB escapes interpolated values by default
  end
end
