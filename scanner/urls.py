from django.urls import path
from . import views
urlpatterns = [path('', views.home, name='home'), path('history/', views.history, name='history'), path('report/<int:pk>/', views.report, name='report')]
