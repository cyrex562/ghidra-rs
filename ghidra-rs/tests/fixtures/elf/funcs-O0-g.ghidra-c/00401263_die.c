
void die(int code)

{
  int code_local;
  
  printf("dying with %d\n",code);
                    /* WARNING: Subroutine does not return */
  exit(code);
}

