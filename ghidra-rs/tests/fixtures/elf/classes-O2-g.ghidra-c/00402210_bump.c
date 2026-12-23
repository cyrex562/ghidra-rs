
/* WARNING: Struct "Widget": ignoring overlapping field "seed_" */
/* non-virtual thunk to Widget::bump(int) */

void __thiscall Widget::bump(Widget *this,int param_1)

{
  *(int *)&(this->super_Named).name_ =
       *(int *)((long)&(this->super_Named).name_ + 4) + param_1 + *(int *)&(this->super_Named).name_
  ;
  return;
}

