
/* DWARF original prototype: void Shape(Shape * this, int id) */

void __thiscall geo::Shape::Shape(Shape *this,int id)

{
  int id_local;
  Shape *this_local;
  
  this->_vptr_Shape = (_func_int_varargs **)&DAT_00409d00;
  this->id_ = id;
  live_count = live_count + 1;
  return;
}

