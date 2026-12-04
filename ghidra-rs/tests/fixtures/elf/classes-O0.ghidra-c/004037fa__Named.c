
/* Named::~Named() */

void __thiscall Named::~Named(Named *this)

{
  ~Named(this);
  operator_delete(this,0x10);
  return;
}

