
/* non-virtual thunk to Widget::~Widget() */

void __thiscall Widget::~Widget(Widget *this)

{
  operator_delete(this + -0x10,0x28);
  return;
}

