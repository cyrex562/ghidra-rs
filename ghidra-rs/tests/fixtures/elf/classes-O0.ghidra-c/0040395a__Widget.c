
/* Widget::~Widget() */

void __thiscall Widget::~Widget(Widget *this)

{
  *(undefined ***)this = &PTR__Widget_00409bb0;
  *(undefined ***)(this + 0x10) = &PTR__Widget_00409be0;
  *(undefined4 *)(this + 0x1c) = 0xffffffff;
  Counted::~Counted((Counted *)(this + 0x10));
  Named::~Named((Named *)this);
  return;
}

