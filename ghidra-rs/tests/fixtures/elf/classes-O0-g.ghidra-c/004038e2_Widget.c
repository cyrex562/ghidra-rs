
/* WARNING: Struct "Widget": ignoring overlapping field "seed_" */
/* DWARF original prototype: void Widget(Widget * this, char * name, int seed) */

void __thiscall Widget::Widget(Widget *this,char *name,int seed)

{
  int seed_local;
  char *name_local;
  Widget *this_local;
  
  Named::Named(&this->super_Named,name);
  Counted::Counted(&this->super_Counted);
  (this->super_Named)._vptr_Named = (_func_int_varargs **)&PTR__Widget_00409bb0;
  (this->super_Counted)._vptr_Counted = (_func_int_varargs **)&PTR__Widget_00409be0;
  *(int *)&(this->super_Counted).field_0xc = seed;
  this->tag_ = seed * 7;
  return;
}

