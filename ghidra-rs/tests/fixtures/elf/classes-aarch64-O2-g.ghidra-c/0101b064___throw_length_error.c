
void std::__1::__throw_length_error(char *__msg)

{
  length_error *this;
  
  this = __cxa_allocate_exception(0x10);
                    /* try { // try from 0101b080 to 0101b087 has its CatchHandler @ 0101b0a0 */
  length_error::length_error(this,__msg);
                    /* WARNING: Subroutine does not return */
  __cxa_throw(this,(type_info *)&length_error::typeinfo,logic_error::~logic_error);
}

