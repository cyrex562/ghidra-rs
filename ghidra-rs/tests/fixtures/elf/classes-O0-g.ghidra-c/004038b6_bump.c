
/* DWARF original prototype: int bump(Counted * this, int by) */

int __thiscall Counted::bump(Counted *this,int by)

{
  int by_local;
  Counted *this_local;
  
  this->count_ = this->count_ + by;
  return this->count_;
}

