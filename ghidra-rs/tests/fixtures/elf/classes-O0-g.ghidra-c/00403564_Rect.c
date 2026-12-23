
/* WARNING: Struct "Rect": ignoring overlapping field "w_" */
/* DWARF original prototype: void Rect(Rect * this, int id, int w, int h) */

void __thiscall geo::Rect::Rect(Rect *this,int id,int w,int h)

{
  int h_local;
  int w_local;
  int id_local;
  Rect *this_local;
  
  Shape::Shape(&this->super_Shape,id);
  (this->super_Shape)._vptr_Shape = (_func_int_varargs **)&PTR__Rect_00409cc8;
  *(int *)&(this->super_Shape).field_0xc = w;
  this->h_ = h;
  return;
}

