
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void demangling_unexpected_handler(void)

{
  cause = "unexpected";
                    /* WARNING: Subroutine does not return */
  std::terminate();
}

