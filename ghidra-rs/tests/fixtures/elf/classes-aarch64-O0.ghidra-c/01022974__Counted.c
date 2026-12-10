
/* Counted::~Counted() */

void __thiscall Counted::~Counted(Counted *this)

{
  ~Counted(this);
  operator_delete(this,0x10);
  return;
}

