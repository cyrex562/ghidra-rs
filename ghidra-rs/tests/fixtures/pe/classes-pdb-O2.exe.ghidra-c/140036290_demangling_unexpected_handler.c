
void __cdecl demangling_unexpected_handler(void)

{
  cause = "unexpected";
                    /* WARNING: Subroutine does not return */
  std::terminate();
}

