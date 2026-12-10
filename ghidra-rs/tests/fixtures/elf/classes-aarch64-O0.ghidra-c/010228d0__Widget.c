
/* non-virtual thunk to Widget::~Widget() */

void __thiscall Widget::~Widget(Widget *this)

{
  ~Widget(this + -0x10);
  return;
}

