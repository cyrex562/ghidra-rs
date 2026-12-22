
/* WARNING: Removing unreachable block (ram,0x0023b088) */
/* WARNING: Removing unreachable block (ram,0x0023b0a8) */

void die(int param_1)

{
  printf("dying with %d\n",param_1);
                    /* WARNING: Subroutine does not return */
  exit(param_1);
}

