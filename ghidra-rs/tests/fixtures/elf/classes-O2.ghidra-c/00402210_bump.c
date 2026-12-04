
/* non-virtual thunk to Widget::bump(int) */

void __thiscall Widget::bump(Widget *this,int param_1)

{
  *(int *)(this + 8) = *(int *)(this + 0xc) + param_1 + *(int *)(this + 8);
  return;
}

