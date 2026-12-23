
int __thiscall Widget::bump(Widget *this,int param_1)

{
  int iVar1;
  
  iVar1 = param_1 + this->seed_ + this->_padding_;
  this->_padding_ = iVar1;
  return iVar1;
}

