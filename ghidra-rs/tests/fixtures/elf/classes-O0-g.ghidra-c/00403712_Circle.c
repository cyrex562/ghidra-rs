
/* WARNING: Struct "Circle": ignoring overlapping field "r_" */
/* DWARF original prototype: void Circle(Circle * this, int id, int r) */

void __thiscall geo::Circle::Circle(Circle *this,int id,int r)

{
  int r_local;
  int id_local;
  Circle *this_local;
  
  Shape::Shape(&this->super_Shape,id);
  (this->super_Shape)._vptr_Shape = (_func_int_varargs **)&PTR__Circle_00409c58;
  *(int *)&(this->super_Shape).field_0xc = r;
  return;
}

