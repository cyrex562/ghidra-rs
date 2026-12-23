
void __cdecl __cxa_call_terminate(void *param_1)

{
  __cxa_begin_catch(param_1);
                    /* WARNING: Subroutine does not return */
  std::terminate();
}

