
char * __thiscall Widget::name(Widget *this)

{
  if (this->seed_ < 1) {
    return "dead";
  }
  return (char *)this->_padding_;
}

