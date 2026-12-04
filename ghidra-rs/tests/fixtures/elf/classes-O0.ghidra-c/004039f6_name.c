
/* Widget::name() const */

undefined * __thiscall Widget::name(Widget *this)

{
  undefined *puVar1;
  
  if (*(int *)(this + 0x1c) < 1) {
    puVar1 = &DAT_00406021;
  }
  else {
    puVar1 = (undefined *)Named::name((Named *)this);
  }
  return puVar1;
}

