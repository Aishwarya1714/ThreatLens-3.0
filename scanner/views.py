from io import BytesIO
from django.shortcuts import render,get_object_or_404,redirect
from django.http import FileResponse
from django.db.models import Count
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer
from reportlab.lib.styles import getSampleStyleSheet
from xml.sax.saxutils import escape
from .models import ScanResult
from .engine import file_analysis,url_analysis,assess,reputation

def home(request):
    context={'total':ScanResult.objects.count(),'counts':ScanResult.objects.values('risk_level').annotate(total=Count('id')).order_by('risk_level')}
    if request.method=='POST':
        kind=request.POST.get('kind'); digest=''
        try:
            if kind in ('file','qr'):
                f=request.FILES.get('file')
                if not f or f.size>10*1024*1024: raise ValueError('Select a file up to 10 MB.')
                data=f.read(); target=f.name
                if kind=='file':
                    digest,findings=file_analysis(data,target)
                    if request.POST.get('lookup'): findings.append(reputation(digest))
                    else: findings.append(('External reputation lookup not requested',0))
                else:
                    import cv2,numpy as np
                    from PIL import Image
                    with Image.open(BytesIO(data)) as im:
                        if im.width*im.height>12000000: raise ValueError('Image exceeds 12 megapixels.')
                        image=cv2.cvtColor(np.array(im.convert('RGB')),cv2.COLOR_RGB2BGR)
                    target,_,_=cv2.QRCodeDetector().detectAndDecode(image)
                    if not target: raise ValueError('No readable QR code found.')
                    findings=url_analysis(target)
            elif kind=='url':
                target=request.POST.get('url','').strip(); findings=url_analysis(target)
            else: return redirect('home')
        except Exception as exc:
            context['error']=str(exc) if isinstance(exc,ValueError) else 'Analysis failed. Check the input and installed dependencies.'
            context['recent']=ScanResult.objects.order_by('-scanned_at')[:6]
            totals={c['risk_level']:c['total'] for c in context['counts']}
            context.update(low=totals.get('Low',0),medium=totals.get('Medium',0),high=totals.get('High',0))
            return render(request,'scanner/home.html',context)
        score,level=assess(findings)
        details='\n'.join(f'+{w}: {n}' for n,w in findings)
        result=ScanResult.objects.create(scan_type=kind,target=target,sha256=digest,score=score,risk_level=level,details=details)
        context.update(result=result,findings=findings,total=ScanResult.objects.count(),counts=ScanResult.objects.values('risk_level').annotate(total=Count('id')).order_by('risk_level'))
    context['recent']=ScanResult.objects.order_by('-scanned_at')[:6]
    totals={c['risk_level']:c['total'] for c in context['counts']}
    context.update(low=totals.get('Low',0),medium=totals.get('Medium',0),high=totals.get('High',0))
    return render(request,'scanner/home.html',context)

def history(request):
    q=request.GET.get('q','')[:200]; results=ScanResult.objects.order_by('-scanned_at')
    if q: results=results.filter(target__icontains=q)
    return render(request,'scanner/history.html',{'results':results[:100],'q':q})

def report(request,pk):
    r=get_object_or_404(ScanResult,pk=pk); buf=BytesIO(); styles=getSampleStyleSheet()
    lines=[Paragraph('ThreatLens 3.0 | Security assessment',styles['Title'])]
    for k,v in [('Target',r.target),('Type',r.scan_type),('SHA-256',r.sha256 or 'Not applicable'),('Risk',f'{r.risk_level} ({r.score}/100)'),('Details',r.details),('Limitations','Heuristic score, not a malware verdict or probability. Low risk does not establish safety.')]:
        lines.extend([Spacer(1,12),Paragraph(escape(k+': '+v).replace('\n','<br/>'),styles['BodyText'])])
    SimpleDocTemplate(buf).build(lines); buf.seek(0)
    return FileResponse(buf,as_attachment=True,filename=f'threatlens-{pk}.pdf')
