
void __cdecl std::__terminate(_func___cdecl_void *param_1)

{
  (*param_1)();
                    /* WARNING: Subroutine does not return */
  __abort_message("terminate_handler unexpectedly returned");
}

