
/* WARNING: Unknown calling convention */

void std::__1::__throw_length_error(char *__msg)

{
  length_error *this;
  
  this = __cxa_allocate_exception(8);
                    /* try { // try from 0001be16 to 0001be21 has its CatchHandler @ 0001be3e */
  length_error::length_error(this,__msg);
                    /* WARNING: Subroutine does not return */
  __cxa_throw(this,(type_info *)&length_error::typeinfo,logic_error::~logic_error);
}

