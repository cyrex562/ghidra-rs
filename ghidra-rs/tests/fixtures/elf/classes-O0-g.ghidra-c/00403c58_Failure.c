
/* DWARF original prototype: void Failure(Failure * this, int code, char * what) */

void __thiscall Failure::Failure(Failure *this,int code,char *what)

{
  char *what_local;
  int code_local;
  Failure *this_local;
  
  this->code_ = code;
  this->what_ = what;
  return;
}

