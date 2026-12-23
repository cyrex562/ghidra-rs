
void __cdecl __cxxabiv1::failed_throw(__cxa_exception *param_1)

{
  __cxa_begin_catch(&param_1->unwindHeader);
                    /* WARNING: Subroutine does not return */
  std::__terminate(param_1->terminateHandler);
}

