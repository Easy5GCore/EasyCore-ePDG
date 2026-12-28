# swu-load: synthetic SWu UEs. See README.md.
IMAGE ?= swu-load:latest

.PHONY: image selftest test clean
image:
	docker build -f image/Dockerfile -t $(IMAGE) .

test:
	python3 -I -m unittest discover -s tests -v

selftest: image
	SWU_LOAD_IMAGE=$(IMAGE) python3 selftest/selftest.py

clean:
	-docker rmi $(IMAGE)
