
bool __cdecl __cxxabiv1::__isOurExceptionClass(_Unwind_Exception *param_1)

{
  return param_1->exception_class >> 8 == 0x434c4e47432b2b;
}

