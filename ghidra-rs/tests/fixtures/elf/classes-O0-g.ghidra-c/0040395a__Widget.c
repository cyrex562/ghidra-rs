
/* WARNING: Struct "Widget": ignoring overlapping field "seed_" */
/* DWARF original prototype: void ~Widget(Widget * this) */

void __thiscall Widget::~Widget(Widget *this)

{
  Widget *this_local;
  
  (this->super_Named)._vptr_Named = (_func_int_varargs **)&PTR__Widget_00409bb0;
  (this->super_Counted)._vptr_Counted = (_func_int_varargs **)&PTR__Widget_00409be0;
  *(undefined4 *)&(this->super_Counted).field_0xc = 0xffffffff;
  Counted::~Counted(&this->super_Counted);
  Named::~Named(&this->super_Named);
  return;
}

