
/* DWARF original prototype: void ~Named(Named * this) */

void __thiscall Named::~Named(Named *this)

{
  Named *this_local;
  
  ~Named(this);
  operator_delete(this,0x10);
  return;
}

