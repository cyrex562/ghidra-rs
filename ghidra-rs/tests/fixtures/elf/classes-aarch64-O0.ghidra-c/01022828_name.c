
/* Widget::name() const */

undefined * __thiscall Widget::name(Widget *this)

{
  undefined *local_28;
  
  if (*(int *)(this + 0x1c) < 1) {
    local_28 = &DAT_01001531;
  }
  else {
    local_28 = (undefined *)Named::name((Named *)this);
  }
  return local_28;
}

