
void __cdecl std::__unexpected(_func___cdecl_void *param_1)

{
  (*param_1)();
                    /* WARNING: Subroutine does not return */
  __abort_message("unexpected_handler unexpectedly returned");
}

