
/* Widget::bump(int) */

void __thiscall Widget::bump(Widget *this,int param_1)

{
  *(int *)(this + 0x18) = *(int *)(this + 0x1c) + param_1 + *(int *)(this + 0x18);
  return;
}

