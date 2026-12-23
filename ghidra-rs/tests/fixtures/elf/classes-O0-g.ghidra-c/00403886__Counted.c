
/* DWARF original prototype: void ~Counted(Counted * this) */

void __thiscall Counted::~Counted(Counted *this)

{
  Counted *this_local;
  
  ~Counted(this);
  operator_delete(this,0x10);
  return;
}

