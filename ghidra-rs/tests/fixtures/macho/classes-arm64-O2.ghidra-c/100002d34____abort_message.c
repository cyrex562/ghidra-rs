
void ___abort_message(char *param_1)

{
  undefined *puVar1;
  undefined1 uStack0000000000000000;
  
  puVar1 = PTR____stderrp_1000280a0;
  _fwrite("libc++abi: ",0xb,1,*(FILE **)PTR____stderrp_1000280a0);
  _vfprintf(*(FILE **)puVar1,param_1,&uStack0000000000000000);
  _fputc(10,*(FILE **)puVar1);
                    /* WARNING: Subroutine does not return */
  _abort();
}

