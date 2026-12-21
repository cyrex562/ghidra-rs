
void die(int param_1)

{
  __printf_chk(2,"dying with %d\n",param_1);
                    /* WARNING: Subroutine does not return */
  exit(param_1);
}

