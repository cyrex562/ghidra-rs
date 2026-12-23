
void FUN_0101502c(FILE *param_1)

{
  if (param_1 == (FILE *)0x0) {
    return;
  }
  if (-1 < param_1->lock) {
    __lockfile(param_1);
  }
  if (param_1->wpos != param_1->wbase) {
    (*param_1->write)(param_1,(uchar *)0x0,0);
  }
  if (param_1->rpos != param_1->rend) {
    (*param_1->seek)(param_1,(long)param_1->rpos - (long)param_1->rend,1);
  }
  return;
}

