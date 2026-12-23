
void log_value(char *tag,int v)

{
  __printf_chk(2,"%s=%d\n",tag,v);
  return;
}

