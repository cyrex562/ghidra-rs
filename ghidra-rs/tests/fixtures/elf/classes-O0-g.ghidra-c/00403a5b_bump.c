
/* WARNING: Struct "Widget": ignoring overlapping field "seed_" */
/* non-virtual thunk to Widget::bump(int) */

void __thiscall Widget::bump(Widget *this,int param_1)

{
  bump((Widget *)&this[-1].super_Counted.count_,param_1);
  return;
}

