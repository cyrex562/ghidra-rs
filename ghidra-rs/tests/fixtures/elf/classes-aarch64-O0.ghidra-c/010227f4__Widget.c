
/* Widget::~Widget() */

void __thiscall Widget::~Widget(Widget *this)

{
  ~Widget(this);
  operator_delete(this,0x28);
  return;
}

