
int risky(int v)

{
  Failure *this;
  int v_local;
  
  if (v % 5 == 4) {
    this = (Failure *)__cxa_allocate_exception(0x10);
    Failure::Failure(this,v,"risky");
                    /* WARNING: Subroutine does not return */
    __cxa_throw(this,&Failure::typeinfo,0);
  }
  return v * 2;
}

