
/* Widget::bump(int) */

void __thiscall Widget::bump(Widget *this,int param_1)

{
  Counted::bump((Counted *)(this + 0x10),param_1 + *(int *)(this + 0x1c));
  return;
}

