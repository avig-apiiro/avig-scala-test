package crypto.dsa

import com.jcraft.jsch.JSch
import com.jcraft.jsch.KeyPair
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameterGenerator
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.DSAGenParameterSpec
import java.security.spec.DSAParameterSpec
import java.security.spec.DSAPublicKeySpec
import java.util.Collections
import java.util.Date
import javax.xml.crypto.dsig.CanonicalizationMethod
import javax.xml.crypto.dsig.DigestMethod
import javax.xml.crypto.dsig.SignatureMethod
import javax.xml.crypto.dsig.Transform
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMSignContext
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec
import javax.xml.crypto.dsig.spec.TransformParameterSpec
import javax.xml.parsers.DocumentBuilderFactory
import org.apache.sshd.common.config.keys.KeyUtils
import org.apache.sshd.common.keyprovider.KeyPairProvider
import org.apache.sshd.common.signature.SignatureDSA
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.DSAKeyPairGenerator
import org.bouncycastle.crypto.generators.DSAParametersGenerator
import org.bouncycastle.crypto.params.DSAKeyGenerationParameters
import org.bouncycastle.crypto.params.DSAParameterGenerationParameters
import org.bouncycastle.crypto.params.DSAParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.DSADigestSigner
import org.bouncycastle.crypto.signers.DSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPair
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
import org.bouncycastle.operator.bc.BcDSAContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import tsec.signature.jca.SHA256withDSA
import tsec.signature.jca.SigErrorM

object DsaSamples {
  private val message: Array[Byte] = "sample message".getBytes(StandardCharsets.UTF_8)

  def dsaWithJcaSignature(): Array[Byte] = {
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withDSA")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def dsaWithJcaGeneratedDomainParameters(): Array[Byte] = {
    val parameterGenerator = AlgorithmParameterGenerator.getInstance("DSA")
    parameterGenerator.init(new DSAGenParameterSpec(3072, 256), new SecureRandom())
    val domainParameters = parameterGenerator.generateParameters().getParameterSpec(classOf[DSAParameterSpec])
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA")
    keyPairGenerator.initialize(domainParameters)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withDSAinP1363Format")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def dsaWithJcaKeyFactory(): Boolean = {
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withDSA")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("DSA")
    val publicKeySpec = keyFactory.getKeySpec(keyPair.getPublic, classOf[DSAPublicKeySpec])
    val publicKey = keyFactory.generatePublic(new DSAPublicKeySpec(publicKeySpec.getY, publicKeySpec.getP, publicKeySpec.getQ, publicKeySpec.getG))
    val verifier = Signature.getInstance("SHA256withDSA")
    verifier.initVerify(publicKey)
    verifier.update(message)
    verifier.verify(signature)
  }

  def dsaWithBouncyCastleProviderDeterministic(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA", "BC")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withDETDSA", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  private def generateBouncyCastleDsaParameters(): DSAParameters = {
    val parametersGenerator = new DSAParametersGenerator(new SHA256Digest())
    parametersGenerator.init(new DSAParameterGenerationParameters(2048, 256, 80, new SecureRandom()))
    parametersGenerator.generateParameters()
  }

  def dsaWithBouncyCastleLightweight(): Array[BigInteger] = {
    val parametersGenerator = new DSAParametersGenerator(new SHA256Digest())
    parametersGenerator.init(new DSAParameterGenerationParameters(2048, 256, 80, new SecureRandom()))
    val domainParameters = parametersGenerator.generateParameters()
    val keyPairGenerator = new DSAKeyPairGenerator()
    keyPairGenerator.init(new DSAKeyGenerationParameters(new SecureRandom(), domainParameters))
    val keyPair = keyPairGenerator.generateKeyPair()

    val digest = new SHA256Digest()
    val hash = new Array[Byte](digest.getDigestSize)
    digest.update(message, 0, message.length)
    digest.doFinal(hash, 0)

    val signer = new DSASigner()
    signer.init(true, new ParametersWithRandom(keyPair.getPrivate, new SecureRandom()))
    signer.generateSignature(hash)
  }

  def dsaWithBouncyCastleLightweightDeterministic(): Array[Byte] = {
    val keyPairGenerator = new DSAKeyPairGenerator()
    keyPairGenerator.init(new DSAKeyGenerationParameters(new SecureRandom(), generateBouncyCastleDsaParameters()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = new DSADigestSigner(new DSASigner(new HMacDSAKCalculator(new SHA256Digest())), new SHA256Digest())
    signer.init(true, keyPair.getPrivate)
    signer.update(message, 0, message.length)
    signer.generateSignature()
  }

  def dsaWithBouncyCastleX509Certificate(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA", "BC")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = new JcaContentSignerBuilder("SHA256withDSA").setProvider("BC").build(keyPair.getPrivate)
    val subject = new X500Name("CN=sample")
    val now = System.currentTimeMillis()
    val certificate = new JcaX509v3CertificateBuilder(
      subject,
      BigInteger.valueOf(now),
      new Date(now),
      new Date(now + 86400000L),
      subject,
      keyPair.getPublic
    ).build(contentSigner)
    certificate.getEncoded
  }

  def dsaWithBouncyCastleBcContentSigner(): Array[Byte] = {
    val keyPairGenerator = new DSAKeyPairGenerator()
    keyPairGenerator.init(new DSAKeyGenerationParameters(new SecureRandom(), generateBouncyCastleDsaParameters()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signatureAlgorithm = new DefaultSignatureAlgorithmIdentifierFinder().find("SHA256withDSA")
    val digestAlgorithm = new DefaultDigestAlgorithmIdentifierFinder().find(signatureAlgorithm)
    val contentSigner = new BcDSAContentSignerBuilder(signatureAlgorithm, digestAlgorithm).build(keyPair.getPrivate)
    val signerOutput = contentSigner.getOutputStream
    signerOutput.write(message)
    signerOutput.close()
    contentSigner.getSignature
  }

  def dsaWithBouncyCastleOpenPgp(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA", "BC")
    keyPairGenerator.initialize(2048)
    val pgpKeyPair = new JcaPGPKeyPair(PublicKeyPacket.VERSION_4, PublicKeyAlgorithmTags.DSA, keyPairGenerator.generateKeyPair(), new Date())
    val contentSignerBuilder = new JcaPGPContentSignerBuilder(PublicKeyAlgorithmTags.DSA, HashAlgorithmTags.SHA256).setProvider("BC")
    val signatureGenerator = new PGPSignatureGenerator(contentSignerBuilder, pgpKeyPair.getPublicKey)
    signatureGenerator.init(PGPSignature.BINARY_DOCUMENT, pgpKeyPair.getPrivateKey)
    signatureGenerator.update(message)
    signatureGenerator.generate().getEncoded
  }

  def dsaWithBouncyCastleOpenPgpLightweight(): Array[Byte] = {
    val keyPairGenerator = new DSAKeyPairGenerator()
    keyPairGenerator.init(new DSAKeyGenerationParameters(new SecureRandom(), generateBouncyCastleDsaParameters()))
    val pgpKeyPair = new BcPGPKeyPair(PublicKeyPacket.VERSION_4, PublicKeyAlgorithmTags.DSA, keyPairGenerator.generateKeyPair(), new Date())
    val contentSignerBuilder = new BcPGPContentSignerBuilder(PublicKeyAlgorithmTags.DSA, HashAlgorithmTags.SHA256)
    val signatureGenerator = new PGPSignatureGenerator(contentSignerBuilder, pgpKeyPair.getPublicKey)
    signatureGenerator.init(PGPSignature.BINARY_DOCUMENT, pgpKeyPair.getPrivateKey)
    signatureGenerator.update(message)
    signatureGenerator.generate().getEncoded
  }

  def dsaWithJsch(): Array[Byte] = {
    val keyPair = KeyPair.genKeyPair(new JSch(), KeyPair.DSA, 1024)
    val publicKey = new ByteArrayOutputStream()
    keyPair.writePublicKey(publicKey, "sample")
    require(publicKey.size() > 0)
    keyPair.getSignature(message)
  }

  def dsaWithXmlDigitalSignature(): String = {
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()

    val documentBuilderFactory = DocumentBuilderFactory.newInstance()
    documentBuilderFactory.setNamespaceAware(true)
    val document = documentBuilderFactory.newDocumentBuilder().newDocument()
    document.appendChild(document.createElement("sample"))

    val signatureFactory = XMLSignatureFactory.getInstance("DOM")
    val reference = signatureFactory.newReference(
      "",
      signatureFactory.newDigestMethod(DigestMethod.SHA256, null),
      Collections.singletonList(signatureFactory.newTransform(Transform.ENVELOPED, null: TransformParameterSpec)),
      null,
      null
    )
    val signedInfo = signatureFactory.newSignedInfo(
      signatureFactory.newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE, null: C14NMethodParameterSpec),
      signatureFactory.newSignatureMethod(SignatureMethod.DSA_SHA256, null),
      Collections.singletonList(reference)
    )
    val keyInfoFactory = signatureFactory.getKeyInfoFactory
    val keyInfo = keyInfoFactory.newKeyInfo(Collections.singletonList(keyInfoFactory.newKeyValue(keyPair.getPublic)))
    signatureFactory.newXMLSignature(signedInfo, keyInfo).sign(new DOMSignContext(keyPair.getPrivate, document.getDocumentElement))
    document.getDocumentElement.getLastChild.getTextContent
  }

  def dsaWithTsec(): Boolean = {
    val verified = for {
      keyPair <- SHA256withDSA.generateKeyPair[SigErrorM]
      signature <- SHA256withDSA.sign[SigErrorM](message, keyPair.privateKey)
      valid <- SHA256withDSA.verifyBool[SigErrorM](message, signature, keyPair.publicKey)
    } yield valid
    verified.getOrElse(false)
  }

  def dsaWithApacheSshd(): Boolean = {
    val keyPair = KeyUtils.generateKeyPair(KeyPairProvider.SSH_DSS, 1024)
    val signer = new SignatureDSA()
    signer.initSigner(null, keyPair.getPrivate)
    signer.update(null, message)
    val signature = signer.sign(null)
    val verifier = new SignatureDSA()
    verifier.initVerifier(null, keyPair.getPublic)
    verifier.update(null, message)
    verifier.verify(null, signature)
  }
}
